/**
 * Core abstract Protocols defining the 3-layer MeowFlow architecture boundaries.
 */

import { ErrorClass, MeowFlowError, type ToolResultEnvelope } from "./errors.js";
import {
  type ApprovalResolution,
  type Message,
  type ModelResponse,
  PermissionTier,
  type Principal,
} from "./models.js";

function validateStrictSchemaNode(schema: Record<string, unknown>, depth = 0): void {
  if (depth > 5) {
    throw new Error("Strict JSON Schema nesting depth cannot exceed 5 levels");
  }
  const nodeType = schema["type"];
  if (nodeType === "object") {
    if (schema["additionalProperties"] !== false) {
      throw new Error("Strict JSON Schema object must set additionalProperties=false");
    }
    const props = schema["properties"] ?? {};
    if (!props || typeof props !== "object" || Array.isArray(props)) {
      throw new Error("Schema 'properties' must be a plain object");
    }
    const reqArr = Array.isArray(schema["required"]) ? (schema["required"] as string[]) : [];
    const req = new Set(reqArr);
    const propKeys = Object.keys(props as Record<string, unknown>);
    const missing = propKeys.filter((k) => !req.has(k)).sort();
    if (missing.length > 0) {
      throw new Error(
        `Strict JSON Schema requires all object properties in 'required'; missing ${JSON.stringify(missing)}`,
      );
    }
    for (const child of Object.values(props as Record<string, unknown>)) {
      if (child && typeof child === "object" && !Array.isArray(child)) {
        validateStrictSchemaNode(child as Record<string, unknown>, depth + 1);
      }
    }
  } else if (nodeType === "array") {
    const items = schema["items"];
    if (items && typeof items === "object" && !Array.isArray(items)) {
      validateStrictSchemaNode(items as Record<string, unknown>, depth + 1);
    }
  }
  for (const variantKey of ["anyOf", "oneOf"]) {
    const variants = schema[variantKey];
    if (Array.isArray(variants)) {
      for (const variant of variants) {
        if (variant && typeof variant === "object" && !Array.isArray(variant)) {
          validateStrictSchemaNode(variant as Record<string, unknown>, depth + 1);
        }
      }
    }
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
  readonly defer_loading: boolean;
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
  public readonly defer_loading: boolean;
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
    defer_loading?: boolean;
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
    this.defer_loading = input.defer_loading ?? false;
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

export interface CapabilityProtocol {
  readonly capability_id: string;
  readonly runs_before: readonly string[];
  readonly runs_after: readonly string[];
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
