/**
 * Core zero-framework Protocols for MeowHarness (Strict ToolSpec, LLM, Tool, Workspace, Sandbox, Verifier).
 */

import type { ToolResultEnvelope } from "./errors.js";
import {
  type Message,
  type ModelResponse,
  PermissionTier,
  type Principal,
  type VerifierStatus,
} from "./models.js";

function checkStrictSchema(schema: Record<string, unknown>, depth = 0): void {
  if (depth > 5) {
    throw new Error("Strict JSON Schema nesting depth cannot exceed 5");
  }
  if (schema["type"] === "object") {
    if (schema["additionalProperties"] !== false) {
      throw new Error("Strict JSON Schema object must set additionalProperties=false");
    }
    const props = (schema["properties"] as Record<string, unknown> | undefined) ?? {};
    const reqList = (schema["required"] as readonly string[] | undefined) ?? [];
    const req = new Set(reqList);
    const missing = Object.keys(props)
      .filter((k) => !req.has(k))
      .sort();
    if (missing.length > 0) {
      throw new Error(`Strict JSON Schema missing required keys: ${JSON.stringify(missing)}`);
    }
    for (const child of Object.values(props)) {
      if (child !== null && typeof child === "object" && !Array.isArray(child)) {
        checkStrictSchema(child as Record<string, unknown>, depth + 1);
      }
    }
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
  public readonly timeout_seconds: number;

  public constructor(input: ToolSpecInput) {
    if (!input.name || input.name.length < 1 || input.name.length > 64) {
      throw new Error("ToolSpec name must be 1..64 chars");
    }
    if (!input.description || input.description.length < 1) {
      throw new Error("ToolSpec description must be non-empty");
    }
    const timeout = input.timeout_seconds ?? 30.0;
    if (timeout <= 0) {
      throw new Error("ToolSpec timeout_seconds must be > 0");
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
