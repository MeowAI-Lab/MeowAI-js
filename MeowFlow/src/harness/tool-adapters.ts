/**
 * Stage 3 Part 2 & 3 Bridges: Adapt `MeowCore.ToolRegistry` & `IsolatedMcpHostPool` to `ToolProtocol`.
 */

import {
  type CanonicalToolEnvelope,
  type OptimisticLockCheckFn,
  PrincipalSpoofingError,
  type ToolRegistry,
  type ToolRuntime,
  assertNoPrincipalSpoofing,
  createToolRuntime,
} from "@meowai/core";

import { PolicyDeniedError, ToolResultEnvelope } from "../domain/errors.js";
import { PermissionTier, type Principal } from "../domain/models.js";
import { type ToolProtocol, ToolSpec } from "../domain/protocols.js";
import type {
  IsolatedMcpHostPool,
  RegisteredMcpTool,
} from "./extensions/customization-slot.js";

export type DepsProviderFn = (principal: Principal) => unknown;
export type UpstreamTokenExtractorFn = (principal: Principal) => string | null;

function canonicalToFlowEnvelope(env: CanonicalToolEnvelope): ToolResultEnvelope {
  if (env.ok) {
    return ToolResultEnvelope.success(env.data, {
      truncated: env.truncated,
      hasMore: env.has_more,
      nextCursor: env.next_cursor,
      idempotencyKey: env.idempotency_key,
      responseFormat: env.response_format,
      toolReferences: env.tool_references,
      dryRun: env.dry_run,
    });
  }
  return ToolResultEnvelope.failure({
    errorCode: env.error_code ?? "TOOL_ERROR",
    hint: env.hint ?? "Inspect tool error and retry with corrected arguments.",
    data: env.data,
    idempotencyKey: env.idempotency_key,
  });
}

export class ToolRegistryToolAdapter implements ToolProtocol {
  public readonly spec: ToolSpec;
  private readonly registry: ToolRegistry;
  private readonly toolName: string;
  private readonly deps: unknown;
  private readonly depsProvider: DepsProviderFn | null;
  private readonly optimisticLockCheck: OptimisticLockCheckFn | null;
  private readonly allowL3Approved: boolean;

  public constructor(
    registry: ToolRegistry,
    toolName: string,
    options: {
      deps?: unknown;
      depsProvider?: DepsProviderFn | null;
      optimisticLockCheck?: OptimisticLockCheckFn | null;
      allowL3Approved?: boolean;
    } = {},
  ) {
    const entry = registry.get(toolName);
    if (!entry) {
      throw new Error(`Tool '${toolName}' is not registered in ToolRegistry`);
    }
    const meta = entry.spec;
    this.registry = registry;
    this.toolName = toolName;
    this.deps = options.deps;
    this.depsProvider = options.depsProvider ?? null;
    this.optimisticLockCheck = options.optimisticLockCheck ?? null;
    this.allowL3Approved = options.allowL3Approved ?? false;
    this.spec = new ToolSpec({
      name: meta.name,
      description: meta.description,
      input_schema: { ...meta.input_schema },
      strict: meta.strict,
      permission_tier: meta.tier as unknown as PermissionTier,
      mutates_workspace: meta.mutates_workspace,
      defer_loading: meta.defer_loading,
      is_egress: meta.is_egress,
      requires_idempotency_key: meta.requires_idempotency_key,
      supports_dry_run: meta.supports_dry_run,
      allow_in_ptc: meta.allow_in_ptc,
      parallel_safe: meta.parallel_safe,
      tags: [...meta.tags],
      timeout_seconds: meta.timeout_seconds,
    });
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const resolvedDeps =
      this.depsProvider !== null ? this.depsProvider(options.principal) : this.deps;
    const rt = createToolRuntime({
      tenant_id: options.principal.tenant_id,
      user_id: options.principal.user_id,
      roles: [...options.principal.roles],
      scopes: options.principal.scopes,
      deps: resolvedDeps,
    });
    const env = await this.registry.dispatch(this.toolName, options.arguments, {
      idempotencyKey: options.idempotencyKey ?? null,
      principalScopes: new Set(options.principal.scopes),
      allowL3Approved: this.allowL3Approved,
      optimisticLockCheck: this.optimisticLockCheck,
      runtime: rt,
    });
    return canonicalToFlowEnvelope(env);
  }
}

export function adaptToolRegistry(
  registry: ToolRegistry,
  options: {
    deps?: unknown;
    depsProvider?: DepsProviderFn | null;
    optimisticLockCheck?: OptimisticLockCheckFn | null;
    allowL3Approved?: boolean;
    toolNames?: readonly string[];
  } = {},
): ToolProtocol[] {
  const names = options.toolNames ? [...options.toolNames] : registry.names();
  return names.map((name) => new ToolRegistryToolAdapter(registry, name, options));
}

export class McpToolAdapter implements ToolProtocol {
  public readonly spec: ToolSpec;
  private readonly pool: IsolatedMcpHostPool;
  private readonly entry: RegisteredMcpTool;
  private readonly upstreamTokenExtractor: UpstreamTokenExtractorFn | null;

  public constructor(
    pool: IsolatedMcpHostPool,
    entry: RegisteredMcpTool,
    options: { upstreamTokenExtractor?: UpstreamTokenExtractorFn | null } = {},
  ) {
    this.pool = pool;
    this.entry = entry;
    this.spec = entry.spec;
    this.upstreamTokenExtractor = options.upstreamTokenExtractor ?? null;
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const upstreamTok =
      this.upstreamTokenExtractor !== null ? this.upstreamTokenExtractor(options.principal) : null;
    return this.pool.invokeVerified({
      namespacedName: this.entry.namespaced_name,
      argumentsObj: options.arguments,
      principal: options.principal,
      idempotencyKey: options.idempotencyKey ?? null,
      upstreamBearerToken: upstreamTok,
    });
  }
}

export function adaptMcpPool(
  pool: IsolatedMcpHostPool,
  options: {
    upstreamTokenExtractor?: UpstreamTokenExtractorFn | null;
    namespacedNames?: readonly string[];
  } = {},
): ToolProtocol[] {
  const entries = options.namespacedNames
    ? options.namespacedNames.map((n) => pool.get(n))
    : pool.listTools();
  return entries.map((entry) => new McpToolAdapter(pool, entry, options));
}

export type GovernedToolHandlerFn = (ctx: {
  arguments: Record<string, unknown>;
  principal: Principal;
  runtime: ToolRuntime;
  idempotencyKey: string | null;
}) => Promise<unknown> | unknown;

export class GovernedFunctionTool implements ToolProtocol {
  public readonly spec: ToolSpec;
  private readonly fn: GovernedToolHandlerFn;
  private readonly deps: unknown;
  private readonly depsProvider: DepsProviderFn | null;

  public constructor(
    fn: GovernedToolHandlerFn,
    options: {
      spec: ToolSpec;
      deps?: unknown;
      depsProvider?: DepsProviderFn | null;
    },
  ) {
    this.fn = fn;
    this.spec = options.spec;
    this.deps = options.deps;
    this.depsProvider = options.depsProvider ?? null;
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    try {
      assertNoPrincipalSpoofing(options.arguments, {
        authenticatedTenantId: options.principal.tenant_id,
        authenticatedUserId: options.principal.user_id,
      });
    } catch (err) {
      if (err instanceof PrincipalSpoofingError) {
        throw new PolicyDeniedError(err.message, { ruleId: "PRINCIPAL_SPOOFING_DENIED" });
      }
      throw err;
    }
    const resolvedDeps =
      this.depsProvider !== null ? this.depsProvider(options.principal) : this.deps;
    const runtime = createToolRuntime({
      tenant_id: options.principal.tenant_id,
      user_id: options.principal.user_id,
      roles: [...options.principal.roles],
      scopes: options.principal.scopes,
      deps: resolvedDeps,
    });
    const out = await this.fn({
      arguments: { ...options.arguments },
      principal: options.principal,
      runtime,
      idempotencyKey: options.idempotencyKey ?? null,
    });
    if (out instanceof ToolResultEnvelope) {
      return out;
    }
    if (out !== null && typeof out === "object" && !Array.isArray(out)) {
      return ToolResultEnvelope.success(out as Record<string, unknown>, {
        idempotencyKey: options.idempotencyKey ?? null,
      });
    }
    return ToolResultEnvelope.success(
      { result: out },
      { idempotencyKey: options.idempotencyKey ?? null },
    );
  }
}

export function governedTool(
  options: {
    name: string;
    description?: string;
    permissionTier?: PermissionTier;
    requireApproval?: boolean;
    inputSchema?: Record<string, unknown>;
    strict?: boolean;
    isEgress?: boolean;
    mutatesWorkspace?: boolean;
    requiresIdempotencyKey?: boolean;
    allowInPtc?: boolean | null;
    tags?: readonly string[];
    deps?: unknown;
    depsProvider?: DepsProviderFn | null;
  },
  fn: GovernedToolHandlerFn,
): GovernedFunctionTool {
  const baseTier = options.permissionTier ?? PermissionTier.L1_REVERSIBLE_WRITE;
  const effTier =
    options.requireApproval &&
    (baseTier === PermissionTier.L0_READ || baseTier === PermissionTier.L1_REVERSIBLE_WRITE)
      ? PermissionTier.L2_HIGH_RISK_WRITE
      : baseTier;
  const spec = new ToolSpec({
    name: options.name.trim(),
    description: (options.description ?? options.name).trim(),
    input_schema: options.inputSchema ?? {
      type: "object",
      properties: {},
      required: [],
      additionalProperties: false,
    },
    strict: options.strict ?? false,
    permission_tier: effTier,
    is_egress: options.isEgress ?? false,
    mutates_workspace: options.mutatesWorkspace ?? false,
    requires_idempotency_key:
      options.requiresIdempotencyKey ?? effTier === PermissionTier.L2_HIGH_RISK_WRITE,
    allow_in_ptc: options.allowInPtc ?? null,
    tags: [...(options.tags ?? [])],
  });
  return new GovernedFunctionTool(fn, {
    spec,
    deps: options.deps,
    depsProvider: options.depsProvider ?? null,
  });
}
