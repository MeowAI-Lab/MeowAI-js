/**
 * Stage 5 Multi-Tenant 5-Dimension Isolation: AsyncLocalStorage Context, OBO Anti-Spoofing,
 * Tenant Namespaces, Multi-LoRA Registry & 7 Managed Hard Locks Runtime Enforcer.
 */

import { AsyncLocalStorage } from "node:async_hooks";
import {
  assertNoPrincipalSpoofing,
  intersectOnBehalfOfScopes,
  PrincipalSpoofingError,
} from "@meowai/core";

import { createManagedHardLocks, type ManagedHardLocks } from "../config.js";
import { utcNowIso } from "../models.js";

export { PrincipalSpoofingError };

const SAFE_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

export class CrossTenantLoraAccessError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "CrossTenantLoraAccessError";
  }
}

export class ManagedHardLockViolationError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "ManagedHardLockViolationError";
  }
}

export interface VerifiedTenantContext {
  readonly org_id: string;
  readonly workspace_id: string;
  readonly app_id: string;
  readonly user_id: string;
  readonly scopes: readonly string[];
  readonly agent_scopes?: readonly string[] | null;
}

export const TENANT_CTX = new AsyncLocalStorage<VerifiedTenantContext>();

export function runWithVerifiedTenantContext<T>(
  ctx: VerifiedTenantContext,
  fn: () => T,
): T {
  return TENANT_CTX.run(ctx, fn);
}

export function getVerifiedTenantContext(): VerifiedTenantContext | undefined {
  return TENANT_CTX.getStore();
}

export function requireVerifiedTenantContext(): VerifiedTenantContext {
  const ctx = TENANT_CTX.getStore();
  if (!ctx) {
    throw new Error("TENANT_CONTEXT_MISSING_FAIL_CLOSED");
  }
  return ctx;
}

export function beforeToolIdentityGuard(
  toolArgs: Record<string, unknown>,
  options: {
    required_scopes?: readonly string[];
    explicit_context?: VerifiedTenantContext | null;
  } = {},
): readonly string[] {
  const ctx = options.explicit_context ?? requireVerifiedTenantContext();
  assertNoPrincipalSpoofing(toolArgs, {
    authenticatedTenantId: ctx.org_id,
    authenticatedUserId: ctx.user_id,
  });
  const effectiveScopes = intersectOnBehalfOfScopes(ctx.scopes, ctx.agent_scopes ?? null);
  if (options.required_scopes && options.required_scopes.length > 0) {
    const missing = options.required_scopes.filter((s) => !effectiveScopes.includes(s));
    if (missing.length > 0) {
      throw new Error(`OBO_SCOPE_INSUFFICIENT:${missing.join(",")}`);
    }
  }
  return effectiveScopes;
}

export class TenantNamespaceResolver {
  private static clean(label: string, value: string): string {
    const clean = value.trim();
    if (!clean || !SAFE_SEGMENT_RE.test(clean)) {
      throw new Error(`INVALID_NAMESPACE_SEGMENT:${label}:${value}`);
    }
    return clean;
  }

  public virtualKeyNamespace(orgId: string, workspaceId = "ws-default"): string {
    return `tenant:${TenantNamespaceResolver.clean("org_id", orgId)}:ws:${TenantNamespaceResolver.clean("workspace_id", workspaceId)}:vk`;
  }

  public promptNamespace(orgId: string, appId = "default-app"): string {
    return `tenant:${TenantNamespaceResolver.clean("org_id", orgId)}:app:${TenantNamespaceResolver.clean("app_id", appId)}:prompt`;
  }

  public toolAllowlistNamespace(orgId: string, workspaceId = "ws-default"): string {
    return `tenant:${TenantNamespaceResolver.clean("org_id", orgId)}:ws:${TenantNamespaceResolver.clean("workspace_id", workspaceId)}:tools`;
  }

  public vectorIndexNamespace(orgId: string, workspaceId: string, kbId: string): string {
    return `tenant:${TenantNamespaceResolver.clean("org_id", orgId)}:ws:${TenantNamespaceResolver.clean("workspace_id", workspaceId)}:vec:${TenantNamespaceResolver.clean("kb_id", kbId)}`;
  }

  public semanticCacheKey(
    orgId: string,
    workspaceId: string,
    modelId: string,
    queryHash: string,
  ): string {
    return `tenant:${TenantNamespaceResolver.clean("org_id", orgId)}:ws:${TenantNamespaceResolver.clean("workspace_id", workspaceId)}:semcache:${TenantNamespaceResolver.clean("model_id", modelId)}:${TenantNamespaceResolver.clean("query_hash", queryHash)}`;
  }

  public assertBelongsToTenant(namespacedKey: string, expectedOrgId: string): void {
    const prefix = `tenant:${TenantNamespaceResolver.clean("org_id", expectedOrgId)}:`;
    if (!namespacedKey.startsWith(prefix)) {
      throw new Error(
        `CROSS_TENANT_NAMESPACE_VIOLATION:expected=${prefix}* got=${namespacedKey}`,
      );
    }
  }
}

export interface LoraAdapterBinding {
  readonly adapter_id: string;
  readonly org_id: string;
  readonly base_model: string;
  readonly adapter_sha256: string;
  readonly rank: number;
  readonly active: boolean;
  readonly registered_at: string;
}

export class MultiLoraTenantRegistry {
  private readonly _adapters = new Map<string, LoraAdapterBinding>();

  public registerAdapter(input: {
    org_id: string;
    base_model: string;
    adapter_id: string;
    adapter_sha256: string;
    rank?: number;
  }): LoraAdapterBinding {
    if (!input.org_id.trim() || !input.base_model.trim() || !input.adapter_id.trim()) {
      throw new Error("LORA_REGISTRATION_FIELDS_REQUIRED");
    }
    if (input.adapter_sha256.trim().length < 32) {
      throw new Error("LORA_ADAPTER_SHA256_REQUIRED");
    }
    const existing = this._adapters.get(input.adapter_id);
    if (existing && existing.org_id !== input.org_id) {
      throw new CrossTenantLoraAccessError(
        `LORA_ADAPTER_ID_OWNED_BY_OTHER_TENANT:${input.adapter_id}`,
      );
    }
    const binding: LoraAdapterBinding = Object.freeze({
      adapter_id: input.adapter_id.trim(),
      org_id: input.org_id.trim(),
      base_model: input.base_model.trim(),
      adapter_sha256: input.adapter_sha256.trim(),
      rank: input.rank ?? 16,
      active: true,
      registered_at: utcNowIso(),
    });
    this._adapters.set(binding.adapter_id, binding);
    return binding;
  }

  public resolveAdapterForRequest(input: {
    org_id: string;
    adapter_id: string;
    base_model?: string | null;
  }): LoraAdapterBinding {
    const binding = this._adapters.get(input.adapter_id);
    if (!binding || !binding.active) {
      throw new CrossTenantLoraAccessError(`LORA_ADAPTER_NOT_FOUND:${input.adapter_id}`);
    }
    if (binding.org_id !== input.org_id) {
      throw new CrossTenantLoraAccessError(
        `CROSS_TENANT_LORA_FORBIDDEN:caller=${input.org_id} adapter=${input.adapter_id}`,
      );
    }
    if (input.base_model && binding.base_model !== input.base_model) {
      throw new CrossTenantLoraAccessError(
        `LORA_BASE_MODEL_MISMATCH:expected=${binding.base_model} got=${input.base_model}`,
      );
    }
    return binding;
  }

  public listAdapters(orgId: string): LoraAdapterBinding[] {
    return [...this._adapters.values()].filter((b) => b.org_id === orgId && b.active);
  }
}

export interface HardLockAuditEvent {
  readonly lock_name: string;
  readonly subject: string;
  readonly reason: string;
  readonly timestamp: string;
}

export class ManagedHardLockEnforcer {
  public readonly locks: ManagedHardLocks;
  public readonly managed_hooks: Set<string>;
  public readonly managed_mcp_servers: Set<string>;
  public readonly managed_permission_rules: Set<string>;
  public readonly managed_read_path_prefixes: Set<string>;
  public readonly managed_domains: Set<string>;
  private readonly _violations: HardLockAuditEvent[] = [];

  public constructor(
    locks?: ManagedHardLocks | null,
    options: {
      managed_hooks?: Iterable<string>;
      managed_mcp_servers?: Iterable<string>;
      managed_permission_rules?: Iterable<string>;
      managed_read_path_prefixes?: Iterable<string>;
      managed_domains?: Iterable<string>;
    } = {},
  ) {
    this.locks = locks ?? createManagedHardLocks();
    this.managed_hooks = new Set(options.managed_hooks ?? ["meowhub-audit", "meowhub-opa"]);
    this.managed_mcp_servers = new Set(options.managed_mcp_servers ?? ["meowhub-core-mcp"]);
    this.managed_permission_rules = new Set(
      options.managed_permission_rules ?? ["managed-default-deny"],
    );
    this.managed_read_path_prefixes = new Set(
      options.managed_read_path_prefixes ?? ["/workspace", "/skills"],
    );
    this.managed_domains = new Set(
      options.managed_domains ?? [
        "api.anthropic.com",
        "api.openai.com",
        "generativelanguage.googleapis.com",
      ],
    );
  }

  private deny(lockName: string, subject: string, reason: string): never {
    this._violations.push(
      Object.freeze({ lock_name: lockName, subject, reason, timestamp: utcNowIso() }),
    );
    throw new ManagedHardLockViolationError(
      `MANAGED_HARD_LOCK_BLOCKED:${lockName}:${subject}:${reason}`,
    );
  }

  public checkHook(hookId: string, isManaged = false): void {
    if (this.locks.allow_managed_hooks_only && !(isManaged || this.managed_hooks.has(hookId))) {
      this.deny("allow_managed_hooks_only", hookId, "unmanaged_hook_forbidden");
    }
  }

  public checkMcpServer(serverId: string, isManaged = false): void {
    if (
      this.locks.allow_managed_mcp_servers_only &&
      !(isManaged || this.managed_mcp_servers.has(serverId))
    ) {
      this.deny("allow_managed_mcp_servers_only", serverId, "unmanaged_mcp_server_forbidden");
    }
  }

  public checkPermissionRule(ruleId: string, isManaged = false): void {
    if (
      this.locks.allow_managed_permission_rules_only &&
      !(isManaged || this.managed_permission_rules.has(ruleId))
    ) {
      this.deny(
        "allow_managed_permission_rules_only",
        ruleId,
        "unmanaged_permission_rule_forbidden",
      );
    }
  }

  public checkReadPath(targetPath: string, isManaged = false): void {
    if (!this.locks.allow_managed_read_paths_only || isManaged) return;
    const raw = targetPath.trim();
    if (!raw || raw.includes("\0") || raw.includes("\\")) {
      this.deny("allow_managed_read_paths_only", raw, "read_path_malformed_or_traversal");
    }
    const segments = raw.split("/");
    if (segments.some((s) => s === "..")) {
      this.deny("allow_managed_read_paths_only", raw, "read_path_traversal_forbidden");
    }
    const norm = raw.replace(/\/+/g, "/").replace(/\/+$/, "") || "/";
    const ok = [...this.managed_read_path_prefixes].some((p) => {
      const cleanP = p.trim().replace(/\/+/g, "/").replace(/\/+$/, "") || "/";
      return norm === cleanP || norm.startsWith(`${cleanP}/`);
    });
    if (!ok) {
      this.deny("allow_managed_read_paths_only", norm, "read_path_outside_managed_roots");
    }
  }

  public checkDomain(domain: string, isManaged = false): void {
    if (!this.locks.allow_managed_domains_only || isManaged) return;
    const host = domain.trim().toLowerCase().replace(/\.+$/, "");
    // Strict RFC 1123 hostname validation (rejects '/', '@', ':', whitespace, path/userinfo injection)
    const RFC_HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;
    if (!host || host.length > 253 || !RFC_HOST_RE.test(host)) {
      this.deny("allow_managed_domains_only", host, "invalid_hostname_format");
    }
    const ok = [...this.managed_domains].some((d) => {
      const cleanD = d.trim().toLowerCase().replace(/\.+$/, "");
      return host === cleanD || host.endsWith(`.${cleanD}`);
    });
    if (!ok) {
      this.deny("allow_managed_domains_only", host, "domain_outside_managed_allowlist");
    }
  }

  public checkBypassPermissionsRequest(requestedBypass: boolean): void {
    if (requestedBypass && this.locks.disable_bypass_permissions_mode) {
      this.deny(
        "disable_bypass_permissions_mode",
        "bypassPermissions",
        "bypass_permissions_disabled_by_managed_policy",
      );
    }
  }

  public checkAutoModeRequest(requestedAutoMode: boolean): void {
    if (requestedAutoMode && this.locks.disable_auto_mode) {
      this.deny(
        "disable_auto_mode",
        "autoMode",
        "auto_mode_disabled_by_managed_policy",
      );
    }
  }

  public get violations(): HardLockAuditEvent[] {
    return [...this._violations];
  }
}
