/**
 * Core zero-framework Protocols for MeowHarness (Strict ToolSpec, LLM, Tool, Workspace, Sandbox, Verifier).
 */

import { lintStrictSchema as coreLintStrictSchema } from "@meowai/core";

import type { ToolResultEnvelope } from "./errors.js";
import {
  type Message,
  type ModelResponse,
  PermissionTier,
  type Principal,
  type VerifierStatus,
} from "./models.js";

function checkStrictSchema(schema: Record<string, unknown>, depth = 0): void {
  const errs = coreLintStrictSchema(schema, depth);
  if (errs.length > 0) {
    throw new Error(errs.join("; "));
  }
}

export interface ToolSpecInput {
  name: string;
  description: string;
  input_schema?: Record<string, unknown>;
  strict?: boolean;
  permission_tier?: PermissionTier;
  bypass_immune?: boolean;
  mutates_workspace?: boolean;
  defer_loading?: boolean;
  is_egress?: boolean;
  requires_idempotency_key?: boolean;
  supports_dry_run?: boolean;
  allow_in_ptc?: boolean | null;
  parallel_safe?: boolean | null;
  tags?: readonly string[];
  timeout_seconds?: number;
}

export class ToolSpec {
  public readonly name: string;
  public readonly description: string;
  public readonly input_schema: Record<string, unknown>;
  public readonly strict: boolean;
  public readonly permission_tier: PermissionTier;
  public readonly bypass_immune: boolean;
  public readonly mutates_workspace: boolean;
  public readonly defer_loading: boolean;
  public readonly is_egress: boolean;
  public readonly requires_idempotency_key: boolean;
  public readonly supports_dry_run: boolean;
  public readonly allow_in_ptc: boolean | null;
  public readonly parallel_safe: boolean | null;
  public readonly tags: readonly string[];
  public readonly timeout_seconds: number;

  public constructor(input: ToolSpecInput) {
    if (!input.name || input.name.length < 1 || input.name.length > 64) {
      throw new Error("ToolSpec name must be 1..64 chars");
    }
    if (!input.description || input.description.length < 1) {
      throw new Error("ToolSpec description must be non-empty");
    }
    const timeout = input.timeout_seconds ?? 30.0;
    if (!Number.isFinite(timeout) || timeout <= 0) {
      throw new Error("ToolSpec timeout_seconds must be a finite number > 0");
    }
    this.name = input.name;
    this.description = input.description;
    this.input_schema = input.input_schema ?? {
      type: "object",
      properties: {},
      required: [],
      additionalProperties: false,
    };
    this.strict = input.strict ?? true;
    this.permission_tier = input.permission_tier ?? PermissionTier.L0_READ;
    this.bypass_immune = input.bypass_immune ?? false;
    this.mutates_workspace = input.mutates_workspace ?? false;
    this.defer_loading = input.defer_loading ?? false;
    this.is_egress = input.is_egress ?? false;
    this.requires_idempotency_key = input.requires_idempotency_key ?? false;
    this.supports_dry_run = input.supports_dry_run ?? false;
    this.allow_in_ptc = input.allow_in_ptc ?? null;
    this.parallel_safe = input.parallel_safe ?? null;
    this.tags = input.tags ? [...input.tags] : [];
    this.timeout_seconds = timeout;

    if (this.strict) {
      checkStrictSchema(this.input_schema);
    }
    Object.freeze(this);
  }
}

/**
 * Structured external ground-truth Verifier verdict (Linter = Prompt 3-part feedback).
 */
export interface VerifierResult {
  readonly status: VerifierStatus;
  readonly passed: boolean;
  readonly summary: string;
  readonly feedback_prompt: string;
  readonly evidence: Record<string, unknown>;
}

export function createVerifierResult(input: {
  status: VerifierStatus;
  passed: boolean;
  summary: string;
  feedback_prompt?: string;
  evidence?: Record<string, unknown>;
}): VerifierResult {
  return Object.freeze({
    status: input.status,
    passed: input.passed,
    summary: input.summary,
    feedback_prompt: input.feedback_prompt ?? "",
    evidence: { ...(input.evidence ?? {}) },
  });
}

export interface LLMGenerateOptions {
  model: string;
  messages: readonly Message[];
  tools?: readonly ToolSpec[];
  allowedTools?: readonly string[] | null;
  toolChoice?: string;
  maxTokens?: number;
  temperature?: number | null;
  metadata?: Record<string, unknown> | null;
}

export interface LLMProviderProtocol {
  readonly provider_name: string;
  countInputTokens(options: {
    model: string;
    messages: readonly Message[];
    tools?: readonly ToolSpec[];
  }): Promise<number>;
  generate(options: LLMGenerateOptions): Promise<ModelResponse>;
}

export interface ToolProtocol {
  readonly spec: ToolSpec;
  execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
    signal?: AbortSignal;
  }): Promise<ToolResultEnvelope>;
}

export interface WorkspaceFilesystemProtocol {
  ls(path?: string): Promise<string[]>;
  readFile(path: string, options?: { offsetLine?: number; limitLines?: number }): Promise<string>;
  writeFile(
    path: string,
    content: string,
    options?: { expectedMtimeMs?: number | null },
  ): Promise<Record<string, unknown>>;
  editFile(
    path: string,
    oldText: string,
    newText: string,
    options?: { expectedMtimeMs?: number | null },
  ): Promise<Record<string, unknown>>;
  delete(path: string): Promise<boolean>;
  glob(pattern: string): Promise<string[]>;
  grep(pattern: string, options?: { path?: string }): Promise<Array<Record<string, unknown>>>;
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
}

export interface VerifierProtocol {
  verify(options: {
    workspaceMutated: boolean;
    messages: readonly Message[];
    context: Record<string, unknown>;
  }): Promise<VerifierResult>;
}

export type ExecutionSurface = "tool" | "ptc" | "subagent" | "skill" | "browser";
