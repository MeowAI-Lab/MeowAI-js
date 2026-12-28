/**
 * Core abstract Protocols defining the 3-layer MeowFlow architecture boundaries.
 */

import { lintStrictSchema as coreLintStrictSchema } from "@meowai/core";

import { ErrorClass, MeowFlowError, type ToolResultEnvelope } from "./errors.js";
import {
  type ApprovalResolution,
  type Message,
  type ModelResponse,
  PermissionTier,
  type Principal,
} from "./models.js";

function validateStrictSchemaNode(schema: Record<string, unknown>, depth = 0): void {
  const errs = coreLintStrictSchema(schema, depth);
  if (errs.length > 0) {
    throw new Error(errs.join("; "));
  }
}

export interface ToolSpecData {
  readonly name: string;
  readonly description: string;
  readonly input_schema: Record<string, unknown>;
  readonly strict: boolean;
  readonly permission_tier: PermissionTier;
  readonly bypass_immune: boolean;
  readonly idempotent: boolean;
  readonly mutates_workspace: boolean;
  readonly defer_loading: boolean;
  readonly is_egress: boolean;
  readonly requires_idempotency_key: boolean;
  readonly supports_dry_run: boolean;
  readonly allow_in_ptc: boolean | null;
  readonly parallel_safe: boolean | null;
  readonly tags: readonly string[];
  readonly timeout_seconds: number;
}

export class ToolSpec implements ToolSpecData {
  public readonly name: string;
  public readonly description: string;
  public readonly input_schema: Record<string, unknown>;
  public readonly strict: boolean;
  public readonly permission_tier: PermissionTier;
  public readonly bypass_immune: boolean;
  public readonly idempotent: boolean;
  public readonly mutates_workspace: boolean;
  public readonly defer_loading: boolean;
  public readonly is_egress: boolean;
  public readonly requires_idempotency_key: boolean;
  public readonly supports_dry_run: boolean;
  public readonly allow_in_ptc: boolean | null;
  public readonly parallel_safe: boolean | null;
  public readonly tags: readonly string[];
  public readonly timeout_seconds: number;
  public readonly has_explicit_schema: boolean;

  public constructor(input: {
    name: string;
    description: string;
    input_schema?: Record<string, unknown>;
    strict?: boolean;
    permission_tier?: PermissionTier;
    bypass_immune?: boolean;
    idempotent?: boolean;
    mutates_workspace?: boolean;
    defer_loading?: boolean;
    is_egress?: boolean;
    requires_idempotency_key?: boolean;
    supports_dry_run?: boolean;
    allow_in_ptc?: boolean | null;
    parallel_safe?: boolean | null;
    tags?: readonly string[];
    timeout_seconds?: number;
  }) {
    if (!input.name || input.name.length > 64) {
      throw new Error("ToolSpec name must be 1..64 chars");
    }
    if (!input.description) {
      throw new Error("ToolSpec description must be non-empty");
    }
    const timeout = input.timeout_seconds ?? 30.0;
    if (timeout <= 0) {
      throw new Error("ToolSpec timeout_seconds must be > 0");
    }
    const strict = input.strict ?? true;
    const schema = input.input_schema
      ? structuredClone(input.input_schema)
      : {
          type: "object",
          properties: {},
          required: [],
          additionalProperties: false,
        };
    if (strict) {
      validateStrictSchemaNode(schema);
    }
    this.name = input.name;
    this.description = input.description;
    this.input_schema = schema;
    this.strict = strict;
    this.permission_tier = input.permission_tier ?? PermissionTier.L0_READ;
    this.bypass_immune = input.bypass_immune ?? false;
    this.idempotent = input.idempotent ?? true;
    this.mutates_workspace = input.mutates_workspace ?? false;
    this.defer_loading = input.defer_loading ?? false;
    this.is_egress = input.is_egress ?? false;
    this.requires_idempotency_key = input.requires_idempotency_key ?? false;
    this.supports_dry_run = input.supports_dry_run ?? false;
    this.allow_in_ptc = input.allow_in_ptc ?? null;
    this.parallel_safe = input.parallel_safe ?? null;
    this.tags = Object.freeze([...(input.tags ?? [])]);
    this.timeout_seconds = timeout;
    this.has_explicit_schema = input.input_schema !== undefined;
    Object.freeze(this);
  }
}

export interface LLMProviderProtocol {
  readonly provider_name: string;
  countInputTokens(options: {
    model: string;
    messages: readonly Message[];
    tools?: readonly ToolSpec[];
  }): Promise<number>;
  generate(options: {
    model: string;
    messages: readonly Message[];
    tools?: readonly ToolSpec[];
    allowedTools?: readonly string[] | null;
    toolChoice?: string;
    maxTokens?: number;
    temperature?: number | null;
    responseFormat?: unknown;
    metadata?: Record<string, unknown> | null;
  }): Promise<ModelResponse>;
  aclose?(): Promise<void>;
}

export interface ToolProtocol {
  readonly spec: ToolSpec;
  execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope>;
}

export interface DurableRuntimeProtocol {
  saveCheckpoint(options: {
    threadId: string;
    checkpointId: string;
    step: number;
    state: Record<string, unknown>;
    parentCheckpointId?: string | null;
  }): Promise<void>;
  loadLatestCheckpoint(options: { threadId: string }): Promise<Record<string, unknown> | null>;
  copyThread(options: {
    sourceThreadId: string;
    targetThreadId: string;
    upToCheckpointId?: string | null;
  }): Promise<string>;
}

export enum GateAction {
  ALLOW = "allow",
  DENY = "deny",
  REQUIRE_APPROVAL = "require_approval",
  MODIFY_INPUT = "modify_input",
}

export function normalizeGateAction(raw: string | GateAction): GateAction {
  const norm = String(raw).trim().toLowerCase();
  if (norm === "ask") return GateAction.REQUIRE_APPROVAL;
  if (
    norm === GateAction.ALLOW ||
    norm === GateAction.DENY ||
    norm === GateAction.REQUIRE_APPROVAL ||
    norm === GateAction.MODIFY_INPUT
  ) {
    return norm;
  }
  throw new Error(`Unknown GateAction: '${raw}'`);
}

export interface GateDecision {
  readonly action: GateAction;
  readonly rule_id: string;
  readonly reason: string;
  readonly bypass_immune: boolean;
  readonly modified_arguments: Record<string, unknown> | null;
  readonly modified_metadata: Record<string, unknown> | null;
  readonly modified_request_updates: Record<string, unknown> | null;
}

export function createGateDecision(
  input: {
    action?: GateAction;
    rule_id?: string;
    reason?: string;
    bypass_immune?: boolean;
    modified_arguments?: Record<string, unknown> | null;
    modified_metadata?: Record<string, unknown> | null;
    modified_request_updates?: Record<string, unknown> | null;
  } = {},
): GateDecision {
  return Object.freeze({
    action: input.action ?? GateAction.ALLOW,
    rule_id: input.rule_id ?? "ALLOW",
    reason: input.reason ?? "",
    bypass_immune: input.bypass_immune ?? false,
    modified_arguments: input.modified_arguments ?? null,
    modified_metadata: input.modified_metadata ?? null,
    modified_request_updates: input.modified_request_updates ?? null,
  });
}

export interface CapabilityProtocol {
  readonly capability_id: string;
  readonly capability_role: "middleware" | "observer" | "guardrail";
  readonly on_failure: "block" | "warn";
  readonly runs_before: readonly string[];
  readonly runs_after: readonly string[];
}

export interface ObserverHookProtocol extends CapabilityProtocol {
  observeBeforeModel(ctx: unknown, request: unknown): Promise<void>;
  observeAfterModel(ctx: unknown, request: unknown, response: unknown): Promise<void>;
}

export interface PolicyGateProtocol extends CapabilityProtocol {
  evaluateToolGate(ctx: unknown, toolReq: unknown): Promise<GateDecision>;
}

export interface WorkspaceFilesystemProtocol {
  ls(relPath?: string): Promise<string[]>;
  readFile(relPath: string, options?: { offsetLine?: number; limitLines?: number }): Promise<string>;
  writeFile(
    relPath: string,
    content: string,
    options?: { expectedMtimeMs?: number | null },
  ): Promise<Record<string, unknown>>;
  editFile(
    relPath: string,
    oldText: string,
    newText: string,
    options?: { expectedMtimeMs?: number | null },
  ): Promise<Record<string, unknown>>;
  delete(relPath: string): Promise<boolean>;
  glob(pattern: string): Promise<string[]>;
  grep(pattern: string, options?: { path?: string }): Promise<Array<Record<string, unknown>>>;
}

export interface OptimisticVersionedRecord<T = unknown> {
  readonly id: string;
  readonly version: number;
  readonly updated_at: string;
  readonly data: T;
}

export class OptimisticConflictError extends MeowFlowError {
  public readonly expected_version: number;
  public readonly actual_version: number;
  public readonly resource_id: string;

  public constructor(options: {
    resourceId: string;
    expectedVersion: number;
    actualVersion: number;
  }) {
    super(
      `Optimistic concurrency conflict on '${options.resourceId}': expected version ${options.expectedVersion}, actual ${options.actualVersion}.`,
      {
        errorClass: ErrorClass.TERMINAL_BUSINESS,
        errorCode: "CONFLICT",
        hint: "Re-read the latest versioned record and retry with the updated version.",
        retryable: true,
      },
    );
    this.resource_id = options.resourceId;
    this.expected_version = options.expectedVersion;
    this.actual_version = options.actualVersion;
  }
}

export function checkOptimisticVersion(options: {
  resourceId: string;
  expectedVersion: number;
  actualVersion: number;
}): number {
  if (options.expectedVersion !== options.actualVersion) {
    throw new OptimisticConflictError(options);
  }
  return options.actualVersion + 1;
}

export interface SandboxRuntimeProtocol {
  readonly backend_name: string;
  reset(): Promise<Record<string, unknown>>;
  step(action: Record<string, unknown>): Promise<Record<string, unknown>>;
  state(): Promise<Record<string, unknown>>;
  close(): Promise<void>;
  execShell(
    argv: readonly string[],
    options?: { cwd?: string; timeoutSeconds?: number },
  ): Promise<Record<string, unknown>>;
  exportArtifact?(relPath: string): Promise<Buffer>;
}

export interface ApprovalBrokerProtocol {
  requestApproval(options: {
    runId: string;
    toolName: string;
    arguments: Record<string, unknown>;
    actionDigest: string;
    principal: Principal;
  }): Promise<string>;
  resolveApproval(options: {
    ticketId: string;
    resolution: ApprovalResolution;
  }): Promise<ApprovalResolution>;
}
